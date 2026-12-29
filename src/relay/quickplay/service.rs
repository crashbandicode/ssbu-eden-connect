//! Stable destination and visit identity shared by the native Online adapters.
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod switching;
/// The player's choice, its file and the rows' statuses (Rulings 1319, 1321).
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod selection;
mod config;
use std::{fs::File, io::Read, net::Ipv4Addr, num::NonZeroU32, path::Path, sync::{atomic::{AtomicBool, Ordering}, OnceLock}};

/// The table has nine rows. Rows 0..5 are compiled in; rows 0..4 keep their ids, tokens and
/// every stored value, and row 4 is Pando. Rows 5..9 are file-defined: the n-th defining line
/// of `online-services.txt` read at boot is row 5 + n. File rows are named in the journal by
/// their token and never by their index, so Pando moving them up one changes no stored value.
/// `EnabledServices` is a `u16` mask; everything else addresses rows through `BUILT_IN_ROWS`,
/// `FILE_ROWS` and the table length.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceId {
    Nintendo,
    EdenNso,
    Internal,
    OpenSmash,
    Pando,
    File1,
    File2,
    File3,
    File4,
}

/// Compiled-in rows.
pub(crate) const BUILT_IN_ROWS: usize = 5;
/// Rows a file can define: the most the parser accepts.
pub(crate) const FILE_ROWS: usize = SERVICES.len() - BUILT_IN_ROWS;
const _: () = assert!(FILE_ROWS == config::MAX_INSTANCES);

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
        ServiceId::Internal | ServiceId::OpenSmash | ServiceId::File1 | ServiceId::File2
            | ServiceId::File3 | ServiceId::File4 => Some(PrivateWriter::OpenSmash),
        // A Pando visit (P2) keeps its private image as the companion does.
        ServiceId::EdenNso | ServiceId::Pando => Some(PrivateWriter::Companion),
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
    /// The token form (`SSCVIS04`): a file row, named in the record by its token and never by its
    /// table index, so a reordered or edited file cannot move a save to another service.
    Token,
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
    /// A digest of a file-row domain, the row's token and the configured installation number.
    FileToken,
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
    /// Read through `ServiceId::banner`; a file row's text lives in the boot table.
    banner: &'static str,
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

    /// A file-defined row: the mock's capabilities, no solo preferences, static storage or tag.
    /// Banner, token and image folder come from the boot table, not from here; the journal and
    /// the image scope are keyed by that token.
    const fn file(id: ServiceId) -> Self {
        Self { origin: Origin::Development, solo_preferences: false, journal: Journal::Token,
               image_scope: ImageScope::FileToken, fixture_settings: true, ..Self::native(id, "", "") }
    }
}

// Credentials and settings are resolved by the selected service's worker only.
// This table contains no addresses or account material.
pub const SERVICES: [Descriptor; 9] = [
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
    // Stage P2: a routed private visit. Its own route, opened only on a fresh check that sees
    // the redirect and every name inside Pando (`relay::quickplay::pando`); hooks map only
    // through the visit's routes. Its folder, journal tag and fingerprint byte are its own, so
    // a Pando save can never open under another service.
    Descriptor { id: ServiceId::Pando, banner: super::pando::text::BANNER, token: "pando",
                 kind: ServiceKind::Stock, origin: Origin::BuiltIn, solo: false,
                 battle_arenas: false, rating: false, local_rooms: false,
                 private: true, storage: storage!("pando"), solo_preferences: false,
                 journal: Journal::Tagged(3), fingerprint_tag: Some(3),
                 image_scope: ImageScope::None, fixture_settings: false },
    Descriptor::file(ServiceId::File1),
    Descriptor::file(ServiceId::File2),
    Descriptor::file(ServiceId::File3),
    Descriptor::file(ServiceId::File4),
];

/// What a file row's defining line says, kept as owned text in the boot table.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FileRow {
    token: String,
    banner: String,
    kind: FileKind,
    /// The row's private title image root, keyed by its token (see `FileRow::new`).
    image_root: String,
}

/// Longest token a defining line may carry; the journal's token field holds exactly this many bytes.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const MAX_TOKEN_BYTES: usize = config::MAX_TOKEN;

#[derive(Debug, PartialEq, Eq)]
enum FileKind {
    OpenSmash { host: Ipv4Addr, port: u16, code: String },
    Nso,
}

/// Where a file-defined OpenSmash-compatible row is reached; the mock's equivalent of the host,
/// port and namespace code its settings file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: Ipv4Addr,
    pub port: u16,
    pub code: &'static str,
}

impl FileRow {
    fn from_instance(instance: &config::Instance<'_>) -> Self {
        let kind = match instance.kind {
            config::Kind::OpenSmash { host, port, code } => FileKind::OpenSmash { host, port, code: code.to_owned() },
            config::Kind::Nso => FileKind::Nso,
        };
        Self::new(instance.token, instance.banner, kind)
    }

    /// The image folder is `file-<token>` under the service folder root. Tokens are lowercase
    /// letters and dashes (`config.rs`), so the name is path-safe, and no built-in folder starts
    /// with `file-`, so a token cannot name another service's folder.
    fn new(token: &str, banner: &str, kind: FileKind) -> Self {
        let image_root = format!("sd:/ultimate/smash-switch-connect/file-{token}/title");
        Self { token: token.to_owned(), banner: banner.to_owned(), kind, image_root }
    }

    /// Same token and every other field equal, without allocating.
    fn matches(&self, instance: &config::Instance<'_>) -> bool {
        self.token == instance.token && self.banner == instance.banner && match (&self.kind, instance.kind) {
            (FileKind::OpenSmash { host, port, code }, config::Kind::OpenSmash { host: h, port: p, code: c }) =>
                *host == h && *port == p && code == c,
            (FileKind::Nso, config::Kind::Nso) => true,
            _ => false,
        }
    }

    /// The enabled-set bit a matching defining line turns on. An OpenSmash-compatible line enables
    /// its own file row `n`; the one NSO-style line enables built-in row 1 and leaves its own file
    /// row occupied and unused, so the row numbering stays as the file defines it.
    fn enabled_bit(&self, n: usize) -> u16 {
        match self.kind {
            FileKind::OpenSmash { .. } => 1 << (BUILT_IN_ROWS + n),
            FileKind::Nso => 1 << ServiceId::EdenNso as u8,
        }
    }
}

/// The boot table's NSO-style line, if it has one (the parser allows at most one).
fn nso_row(boot: &[FileRow]) -> Option<&FileRow> {
    boot.iter().take(FILE_ROWS).find(|row| matches!(row.kind, FileKind::Nso))
}

/// The file's defining lines as read once at boot. Written once, so a row index and its token
/// cannot change under the registry, the route byte or the journal; a changed file needs a restart.
static BOOT_ROWS: OnceLock<Box<[FileRow]>> = OnceLock::new();

fn boot_rows() -> &'static [FileRow] { BOOT_ROWS.get().map_or(&[], |rows| rows) }

/// The defining lines of a file, in file order. A rejected file defines none.
#[cfg(test)]
fn file_rows(bytes: &[u8]) -> Box<[FileRow]> { boot_file(bytes).0 }

/// The defining lines and whether the X and Y hold is on. A rejected file defines none and
/// leaves the hold on, as no file does.
fn boot_file(bytes: &[u8]) -> (Box<[FileRow]>, bool) {
    config::parse(bytes).map_or_else(
        |_| (Box::default(), true),
        |accepted| (accepted.instances().map(FileRow::from_instance).collect(), !accepted.gc_switch_off()),
    )
}

/// Holding X and Y alone at Main switches the service like L3 (a GameCube controller has
/// no stick click). On unless the boot file carries `gc-switch-off`.
static GC_SWITCH: AtomicBool = AtomicBool::new(true);

/// Read by the native input thread at each top-menu sample.
pub fn gc_switch() -> bool { GC_SWITCH.load(Ordering::Relaxed) }

/// Reads the file's defining lines and the hold setting once, at boot on the plugin thread.
/// Later calls change nothing.
pub fn init_boot_table(path: &Path) {
    let (rows, hold) = File::open(path).ok().and_then(read_limited)
        .map_or_else(|| (Box::default(), true), |bytes| boot_file(&bytes));
    if BOOT_ROWS.set(rows).is_ok() { GC_SWITCH.store(hold, Ordering::Relaxed); }
}

fn read_limited(reader: impl Read) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(config::max_file_bytes() as u64 + 1).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

impl ServiceId {
    pub fn descriptor(self) -> &'static Descriptor { &SERVICES[self as usize] }

    /// A file row's boot-table entry, if this is a file row the boot file defined.
    fn file_row(self) -> Option<&'static FileRow> {
        (self as usize).checked_sub(BUILT_IN_ROWS).and_then(|n| boot_rows().get(n))
    }

    /// The one place a row's banner is read, for built-in and file rows alike.
    pub fn banner(self) -> &'static str { self.banner_in(boot_rows()) }

    /// `banner` against a given boot table. Row 1 shows the boot table's NSO-style line banner
    /// when there is one; its token and every stored value keep the built-in identity.
    fn banner_in(self, boot: &[FileRow]) -> &str {
        if self == ServiceId::EdenNso {
            if let Some(row) = nso_row(boot) { return row.banner.as_str(); }
        }
        match (self as usize).checked_sub(BUILT_IN_ROWS).and_then(|n| boot.get(n)) {
            Some(row) => row.banner.as_str(),
            None => self.descriptor().banner,
        }
    }

    /// The file may supply arbitrary display text, even for the built-in NSO row.
    /// Only the compiled label may reach the event log.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn log_banner(self) -> &'static str {
        match self.descriptor().banner {
            "" => "Private service ready",
            fixed => fixed,
        }
    }

    /// The one place a row's token is read.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn token(self) -> &'static str {
        self.file_row().map_or_else(|| self.descriptor().token, |row| row.token.as_str())
    }

    pub fn is_file_row(self) -> bool { self as usize >= BUILT_IN_ROWS }

    /// A file row defined as NSO-style stays occupied but is never selected: row 1 shows its banner.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn is_nso_file_row(self) -> bool {
        self.file_row().is_some_and(|row| matches!(row.kind, FileKind::Nso))
    }

    /// Speaks the OpenSmash protocol inside the fenced private mode: the OpenSmash-compatible
    /// kind, private, and with an OpenSmash writer. The TCP redirect admits exactly these rows.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn opensmash_compatible(self) -> bool {
        let row = self.descriptor();
        row.kind == ServiceKind::OpenSmashCompatible && row.private
            && private_writer(self) == Some(PrivateWriter::OpenSmash)
    }

    /// Host, port and namespace code of a file-defined OpenSmash-compatible row.
    pub fn endpoint(self) -> Option<Endpoint> {
        match &self.file_row()?.kind {
            FileKind::OpenSmash { host, port, code } => Some(Endpoint { host: *host, port: *port, code }),
            FileKind::Nso => None,
        }
    }

    /// The private title image root: a built-in's static folder, or a file row's `file-<token>`
    /// folder from the boot table. `None` for Nintendo and for a file row the file did not define.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn image_root(self) -> Option<&'static str> { self.image_root_in(boot_rows()) }

    /// `image_root` against a given boot table. The NSO-style line's own row has no private save.
    #[cfg(any(test, target_os = "switch"))]
    fn image_root_in(self, boot: &[FileRow]) -> Option<&str> {
        match (self as usize).checked_sub(BUILT_IN_ROWS) {
            Some(n) => boot.get(n)
                .filter(|row| matches!(row.kind, FileKind::OpenSmash { .. }))
                .map(|row| row.image_root.as_str()),
            None => self.descriptor().storage.as_ref().map(|storage| storage.image_root),
        }
    }

    /// The neutral default image for a first save. A file row uses the mock row's: only the image
    /// root is per token.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn default_image(self) -> Option<&'static str> {
        let owner = if self.is_file_row() { ServiceId::Internal } else { self };
        owner.descriptor().storage.as_ref().map(|storage| storage.default_image)
    }

    /// The service whose journal records carry this tagged service byte.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn from_journal_tag(tag: u8) -> Option<Self> {
        SERVICES.iter().find(|entry| entry.journal == Journal::Tagged(tag)).map(|entry| entry.id)
    }

    /// The file row the boot table defines under this journal token.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn from_journal_token(token: &str) -> Option<Self> {
        file_service_in(boot_rows(), token)
    }

    /// The service whose journal records use the original untagged form.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn from_legacy_journal() -> Option<Self> {
        SERVICES.iter().find(|entry| entry.journal == Journal::Legacy).map(|entry| entry.id)
    }
}

/// The OpenSmash-compatible file row a boot table holds under `token`, by the token alone. The
/// NSO-style line's own row has no private save, so it never resolves.
#[cfg(any(test, target_os = "switch"))]
fn file_service_in(boot: &[FileRow], token: &str) -> Option<ServiceId> {
    const FILE: [ServiceId; FILE_ROWS] = [ServiceId::File1, ServiceId::File2, ServiceId::File3, ServiceId::File4];
    boot.iter().take(FILE_ROWS)
        .position(|row| row.token == token && matches!(row.kind, FileKind::OpenSmash { .. }))
        .map(|n| FILE[n])
}

#[derive(Clone, Copy)]
pub struct EnabledServices(u16);
const _: () = assert!(SERVICES.len() <= u16::BITS as usize);

/// Bit per row, in table order: every built-in row, plus each development row whose bit is in
/// `named`. The only place that turns `origin` into the enabled set.
fn enabled_mask(origins: impl Iterator<Item = Origin>, named: u16) -> u16 {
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

    fn read(reader: impl Read) -> Self { Self::read_with(reader, boot_rows()) }

    /// A bare token enables its development row. A defining line enables the file row the boot
    /// table holds under the same token, and only when every field is the same; one that differs
    /// or is not in the boot table enables nothing (it needs a restart) and the rest still counts.
    /// The NSO-style defining line enables row 1 (`EdenNso`), as the bare `eden-nso` line does.
    fn read_with(reader: impl Read, boot: &[FileRow]) -> Self {
        let Some(bytes) = read_limited(reader) else { return Self::default() };
        match config::parse(&bytes) {
            Ok(accepted) => {
                let defined = accepted.instances().fold(0u16, |mask, instance| {
                    match boot.iter().take(FILE_ROWS).position(|row| row.token == instance.token) {
                        Some(n) if boot[n].matches(instance) => mask | boot[n].enabled_bit(n),
                        _ => mask,
                    }
                });
                Self(enabled_mask(SERVICES.iter().map(|entry| entry.origin),
                                  u16::from(accepted.named_mask()) | defined))
            }
            Err(_) => Self::default(),
        }
    }

    // Public like `load`: the set is the crate's public type and these are its readers in every
    // build (the host lib build has no picker; the L3 cycle that read it there is gone).

    /// The row is offered (Rulings 1319, 1321: the picker lists exactly these rows).
    pub fn includes(self, id: ServiceId) -> bool { self.0 & (1 << id as u8) != 0 }

    /// The mask, kept in one atomic for the picker.
    pub fn mask(self) -> u16 { self.0 }

    /// A mask published earlier by `mask`. Nintendo is always in it.
    pub fn from_mask(mask: u16) -> Self { Self(mask | 1 << ServiceId::Nintendo as u8) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_writer_belongs_to_the_selected_service() {
        assert_eq!(private_writer(ServiceId::Nintendo), None);
        assert_eq!(private_writer(ServiceId::EdenNso), Some(PrivateWriter::Companion));
        assert_eq!(private_writer(ServiceId::Pando), Some(PrivateWriter::Companion));
        for service in [ServiceId::Internal, ServiceId::OpenSmash, ServiceId::File1, ServiceId::File2,
                        ServiceId::File3, ServiceId::File4] {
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
        assert_eq!(ServiceId::from_journal_tag(3), Some(Pando));
        for tag in [0, 4, 5, 255] { assert_eq!(ServiceId::from_journal_tag(tag), None); }
        for entry in &SERVICES {
            match entry.journal {
                Journal::Tagged(tag) => assert_eq!(ServiceId::from_journal_tag(tag), Some(entry.id)),
                Journal::Legacy => assert_eq!(ServiceId::from_legacy_journal(), Some(entry.id)),
                Journal::None => assert!(entry.id == Nintendo, "{:?}", entry.id),
                Journal::Token => assert!(entry.id.is_file_row(), "{:?}", entry.id),
            }
        }
    }
    #[test]
    fn the_private_service_set_is_the_set_with_a_writer() {
        use ServiceId::*;
        for id in [Nintendo, EdenNso, Internal, OpenSmash, Pando, File1, File2, File3, File4] {
            assert_eq!(private_writer(id).is_some(), id != Nintendo, "{id:?}");
            assert_eq!(id.descriptor().private, private_writer(id).is_some(), "{id:?}");
        }
    }
    // Rulings 1319/1321: the L3 cycle (`EnabledServices::next`, `CYCLE`) is gone; the picker lists
    // the enabled rows and the player picks one. The tests that walked the cycle now check the
    // enabled set itself, through `rows` below, which lists it in the order the old cycle used,
    // so every expected list stays as it was written.

    /// Was `selecting_cycles_the_built_ins_and_the_named_development_services`: the same lists,
    /// as the set of enabled rows instead of the steps of a cycle.
    #[test]
    fn the_built_ins_and_the_named_development_services_are_enabled() {
        use ServiceId::*;
        let all = EnabledServices::read(&b"opensmash-official\r\nnintendo\r\nopensmash-mock\r\neden-nso"[..]);
        assert_eq!(rows(all), [Nintendo, Pando, EdenNso, Internal, OpenSmash]);
        let private = EnabledServices::read(&b"opensmash-mock\n"[..]);
        assert_eq!(rows(private), [Nintendo, Pando, Internal, OpenSmash]);
        assert!(!private.includes(EdenNso));
        assert_eq!(rows(EnabledServices::default()), [Nintendo, Pando, OpenSmash]);
        for entry in &SERVICES { assert_eq!(entry.id.descriptor().id, entry.id); }
    }

    /// Was `the_next_press_reads_a_new_list_but_keeps_the_old_request_snapshot`: each load reads
    /// the list again and an earlier set keeps what it read.
    #[test]
    fn each_load_reads_the_list_again_and_an_earlier_set_keeps_its_rows() {
        let path = std::env::temp_dir().join(format!("ssc-enabled-services-{}.txt", std::process::id()));
        std::fs::write(&path, b"opensmash-mock").unwrap();
        let first = EnabledServices::load(&path);
        std::fs::write(&path, b"eden-nso").unwrap();
        let second = EnabledServices::load(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(first.includes(ServiceId::Internal) && !first.includes(ServiceId::EdenNso));
        assert!(second.includes(ServiceId::EdenNso) && !second.includes(ServiceId::Internal));
        // No file: the built-ins only.
        assert_eq!(EnabledServices::load(&path).0, EnabledServices::default().0);
    }

    #[test]
    fn invalid_service_list_discards_every_development_entry() {
        // Every one of these gives the built-ins only.
        for bytes in [&b"opensmash-mock\nunknown"[..], b"eden-nso\neden-nso",
                      b"eden-nso\n\nopensmash-mock", b"eden-nso\n\xff", &[b'x'; 256], &[b'n'; 4096]] {
            let set = EnabledServices::read(bytes);
            assert_eq!(set.0, EnabledServices::default().0, "{bytes:?}");
        }
        struct InterruptedFile;
        impl Read for InterruptedFile {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(EnabledServices::read(InterruptedFile).0, EnabledServices::default().0);
    }

    /// The order the old L3 cycle used; only the tests list the enabled rows in it.
    const ORDER: [ServiceId; SERVICES.len()] = [
        ServiceId::Nintendo, ServiceId::Pando, ServiceId::EdenNso, ServiceId::Internal,
        ServiceId::OpenSmash, ServiceId::File1, ServiceId::File2, ServiceId::File3, ServiceId::File4,
    ];

    /// The enabled rows, in `ORDER`.
    fn rows(set: EnabledServices) -> Vec<ServiceId> {
        ORDER.into_iter().filter(|id| set.includes(*id)).collect()
    }

    /// The rows enabled; the old name, kept for the tests written against it.
    fn cycle(set: EnabledServices) -> Vec<ServiceId> { rows(set) }

    #[test]
    fn the_enabled_set_is_the_built_ins_plus_the_named_development_rows_in_table_order() {
        use ServiceId::*;
        // No file, an empty file, a file of only built-in tokens, and defining lines.
        for bytes in [&b""[..], b"nintendo", b"opensmash-official", b"nintendo\nopensmash-official\n",
                      b"lab = opensmash, Lab, 10.0.0.7, 39421, LabCode",
                      b"lab = nso, Lab NSO\nopensmash-official", b"dev = nso, Dev\r\n"] {
            assert_eq!(cycle(EnabledServices::read(bytes)), [Nintendo, Pando, OpenSmash], "{bytes:?}");
        }
        assert_eq!(cycle(EnabledServices::default()), [Nintendo, Pando, OpenSmash]);
        // Every subset and order of the two development tokens, with and without a built-in line.
        let token = |id| if id == EdenNso { "eden-nso" } else { "opensmash-mock" };
        let named: [&[ServiceId]; 5] = [&[], &[EdenNso], &[Internal], &[EdenNso, Internal], &[Internal, EdenNso]];
        for ids in named {
            for built_in in ["", "nintendo\n", "opensmash-official\n"] {
                let lines: Vec<_> = ids.iter().map(|id| token(*id)).collect();
                let text = format!("{built_in}{}", lines.join("\n"));
                let mut want: Vec<_> = ids.to_vec();
                want.sort_by_key(|id| *id as u8);
                want.splice(0..0, [Nintendo, Pando]);
                want.push(OpenSmash);
                assert_eq!(cycle(EnabledServices::read(text.as_bytes())), want, "{text:?}");
            }
        }        assert_eq!(cycle(EnabledServices::read(&b"opensmash-mock"[..])), [Nintendo, Pando, Internal, OpenSmash]);
        assert_eq!(cycle(EnabledServices::read(&b"eden-nso"[..])), [Nintendo, Pando, EdenNso, OpenSmash]);
        assert_eq!(cycle(EnabledServices::read(&b"opensmash-mock\neden-nso"[..])),
                   [Nintendo, Pando, EdenNso, Internal, OpenSmash]);
        // An nso defining line together with the bare eden-nso line is rejected whole (stage 2c).
        assert_eq!(cycle(EnabledServices::read(&b"eden-nso\nlab = nso, Lab"[..])), [Nintendo, Pando, OpenSmash]);
    }

    /// Was `a_service_not_in_the_set_returns_to_nintendo` (the cycle's answer for a row not in the
    /// set). The picker does not offer such a row, and a stored choice of it is Nintendo
    /// (`selection::tests::a_removed_file_row_or_a_row_the_list_no_longer_enables_is_nintendo`).
    #[test]
    fn a_service_not_in_the_set_is_not_offered() {
        let offered = selection::Offered::of(EnabledServices::default());
        assert!(!offered.contains(ServiceId::Internal) && !offered.contains(ServiceId::EdenNso));
        assert!(offered.contains(ServiceId::Nintendo));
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
        let file = bind(ServiceId::File2, 7);
        for other in [ServiceScope::Stock, ServiceScope::Closed, bind(ServiceId::File1, 7),
                      bind(ServiceId::Internal, 7), bind(ServiceId::File2, 8)] {
            assert_ne!(file, other);
        }
    }

    // ---- file-defined rows (stage 2b) ----

    fn row(token: &str, port: u16) -> String { format!("{token} = opensmash, {token} Online, 10.0.0.7, {port}, Code") }
    fn lines(rows: &[String]) -> String { rows.join("\n") }
    /// The cycle for a reload of `text` against the boot table read from `boot`.
    fn cycle_of(boot: &str, text: &str) -> Vec<ServiceId> {
        cycle(EnabledServices::read_with(text.as_bytes(), &file_rows(boot.as_bytes())))
    }

    #[test]
    fn rows_zero_to_three_are_unchanged_four_is_pando_and_five_to_eight_are_file_rows_with_the_mock_capabilities() {
        use ServiceId::*;
        assert_eq!(SERVICES.len(), 9);
        for (index, entry) in SERVICES.iter().enumerate() { assert_eq!(entry.id as usize, index); }
        assert_eq!([Nintendo, EdenNso, Internal, OpenSmash, Pando].map(|id| id as u8), [0, 1, 2, 3, 4]);
        assert_eq!([Nintendo, EdenNso, Internal, OpenSmash, Pando].map(ServiceId::token),
                   ["nintendo", "eden-nso", "opensmash-mock", "opensmash-official", "pando"]);
        assert_eq!([Nintendo, EdenNso, Internal, OpenSmash, Pando].map(ServiceId::banner),
                   ["Nintendo Online", "Eden NSO", "Mock OpenSmash Online", "OpenSmash Online", "Pando Online"]);
        let mock = Internal.descriptor();
        for id in [File1, File2, File3, File4] {
            let d = id.descriptor();
            assert!(id.is_file_row());
            assert_eq!((d.kind, d.origin), (ServiceKind::OpenSmashCompatible, Origin::Development), "{id:?}");
            assert_eq!((d.solo, d.battle_arenas, d.rating, d.local_rooms, d.private),
                       (mock.solo, mock.battle_arenas, mock.rating, mock.local_rooms, mock.private), "{id:?}");
            // Like the mock, a file row takes the loader vector and identity from the fixture settings.
            assert!(d.storage.is_none() && !d.solo_preferences && d.fixture_settings, "{id:?}");
            assert_eq!((d.journal, d.fingerprint_tag, d.image_scope), (Journal::Token, None, ImageScope::FileToken), "{id:?}");
            assert!(!EnabledServices::default().includes(id), "{id:?}");
        }
        for id in [Nintendo, Pando, EdenNso, Internal, OpenSmash] { assert!(!id.is_file_row(), "{id:?}"); }
        assert_eq!(FILE_ROWS, 4);
    }

    #[test]
    fn one_to_four_file_rows_follow_the_built_ins_in_table_order() {
        use ServiceId::*;
        let names = ["aa", "bb", "cc", "dd"];
        for count in 1..=4 {
            let text = lines(&names[..count].iter().enumerate().map(|(i, t)| row(t, 100 + i as u16)).collect::<Vec<_>>());
            let mut want = vec![Nintendo, Pando, OpenSmash];
            want.extend([File1, File2, File3, File4].into_iter().take(count));
            assert_eq!(cycle_of(&text, &text), want, "{count} rows");
        }
        // Every enabled file row is offered in the picker, after OpenSmash and Pando; one the
        // list does not enable is not (was: the cycle's steps OpenSmash, File1, File2, Nintendo).
        let set = EnabledServices::read_with(lines(&[row("aa", 1), row("bb", 2)]).as_bytes(),
                                             &file_rows(lines(&[row("aa", 1), row("bb", 2)]).as_bytes()));
        assert_eq!(selection::Offered::of(set).as_slice(), [OpenSmash, Pando, File1, File2, Nintendo]);
        assert!(!set.includes(File3));
    }

    /// Was `a_return_to_nintendo_does_not_hide_the_rest_of_the_l3_cycle`: it kept the cycle going
    /// past a failed row (`after_fallback`). There is no cycle: the choice stays on the failed row
    /// (`selection::tests::a_signed_out_or_unreachable_choice_stays_selected`). Since ad37728
    /// (Ruling 1319) a reload that removes the chosen row holds the choice as it is: the switch
    /// gets no target, and the choice does not become Nintendo by itself.
    #[test]
    fn a_reload_that_removes_the_chosen_row_holds_the_choice() {
        use ServiceId::*;
        let text = lines(&[row("aa", 1), row("bb", 2), row("cc", 3), row("dd", 4)]);
        let boot = file_rows(text.as_bytes());
        let enabled = EnabledServices::read_with(text.as_bytes(), &boot);
        let choice = selection::Selection::new();
        choice.publish_offered(enabled);
        assert_eq!(choice.choose(File2), Some(Nintendo));
        assert_eq!(choice.target(enabled), Ok(File2));
        let changed = lines(&[row("aa", 1), row("cc", 3)]);
        let reduced = EnabledServices::read_with(changed.as_bytes(), &boot);
        assert_eq!(choice.target(reduced), Err(File2));
        assert_eq!(choice.selected(), File2);
        assert!(!choice.nintendo_selected());
    }

    #[test]
    fn bare_tokens_and_defining_lines_mix_in_any_order() {
        use ServiceId::*;
        let text = format!("opensmash-mock\n{}\neden-nso\n{}\nnintendo", row("aa", 1), row("bb", 2));
        assert_eq!(cycle_of(&text, &text), [Nintendo, Pando, EdenNso, Internal, OpenSmash, File1, File2]);
        // Order in the file does not move a row: the boot table fixes the index.
        let reordered = format!("{}\neden-nso\n{}\nopensmash-mock", row("bb", 2), row("aa", 1));
        assert_eq!(cycle_of(&text, &reordered), [Nintendo, Pando, EdenNso, Internal, OpenSmash, File1, File2]);
        let only_second = row("bb", 2);
        assert_eq!(cycle_of(&text, &only_second), [Nintendo, Pando, OpenSmash, File2]);
    }

    #[test]
    fn a_defining_line_that_differs_from_the_boot_table_or_is_not_in_it_enables_nothing_and_the_rest_counts() {
        use ServiceId::*;
        let boot = lines(&[row("aa", 1), row("bb", 2), row("cc", 3)]);
        // Same fields: all three.
        assert_eq!(cycle_of(&boot, &boot), [Nintendo, Pando, OpenSmash, File1, File2, File3]);
        // bb differs by port, dd is unknown: only aa and cc enable, plus the bare mock token.
        let text = format!("opensmash-mock\n{}\n{}\n{}\n{}", row("aa", 1), row("bb", 9), row("cc", 3), row("dd", 4));
        assert_eq!(cycle_of(&boot, &text), [Nintendo, Pando, Internal, OpenSmash, File1, File3]);
        // One field at a time: banner, host, port, code, token, kind.
        let line = |banner: &str, host: &str, port: &str, code: &str, token: &str, kind: &str| {
            if kind == "nso" { format!("{token} = nso, {banner}") }
            else { format!("{token} = {kind}, {banner}, {host}, {port}, {code}") }
        };
        let base = ["Lab", "10.0.0.7", "5", "Code", "aa", "opensmash"];
        let boot = line(base[0], base[1], base[2], base[3], base[4], base[5]);
        let same = cycle_of(&boot, &boot);
        assert_eq!(same, [Nintendo, Pando, OpenSmash, File1]);
        for (field, value) in [(0, "Lab2"), (1, "10.0.0.8"), (1, "192.168.0.7"), (2, "6"), (3, "Code2"), (3, "code"), (4, "ab"), (5, "nso")] {
            let mut f = base;
            f[field] = value;
            let text = line(f[0], f[1], f[2], f[3], f[4], f[5]);
            assert_eq!(cycle_of(&boot, &text), [Nintendo, Pando, OpenSmash], "{field} -> {value}");
        }
    }

    // Stage 2c: changed from the 2b test `an_nso_defining_line_is_accepted_but_not_enabled_and_keeps_its_row`.
    // The nso line now enables row 1 (EdenNso) and still keeps its own file row, unused.
    #[test]
    fn an_nso_defining_line_enables_row_one_and_keeps_its_own_row_unused() {
        use ServiceId::*;
        let text = format!("aa = nso, Dev NSO\n{}", row("bb", 2));
        assert_eq!(file_rows(text.as_bytes()).len(), 2);
        // The nso line holds row 4, so the OpenSmash line after it is row 5 (as in 2b).
        assert_eq!(cycle_of(&text, &text), [Nintendo, Pando, EdenNso, OpenSmash, File2]);
        let only_nso = "aa = nso, Dev NSO";
        assert_eq!(cycle_of(only_nso, only_nso), [Nintendo, Pando, EdenNso, OpenSmash]);
        // Its own file row is never enabled, whatever the file says.
        assert!(!EnabledServices::read_with(only_nso.as_bytes(), &file_rows(only_nso.as_bytes())).includes(File1));
        // The bare eden-nso line cannot join it: the file is rejected whole.
        assert_eq!(cycle_of(&text, &format!("eden-nso\n{only_nso}")), [Nintendo, Pando, OpenSmash]);
    }

    #[test]
    fn the_nso_line_with_opensmash_lines_keeps_the_2b_numbering() {
        use ServiceId::*;
        let text = format!("{}\nab = nso, Dev NSO\n{}\nopensmash-mock", row("aa", 1), row("cc", 3));
        // Rows: aa = 4, ab (nso) = 5, cc = 6. Row 5 is occupied and unused.
        assert_eq!(cycle_of(&text, &text), [Nintendo, Pando, EdenNso, Internal, OpenSmash, File1, File3]);
        let rows = file_rows(text.as_bytes());
        assert_eq!(rows[1].token, "ab");
        assert!(!EnabledServices::read_with(text.as_bytes(), &rows).includes(File2));
    }

    #[test]
    fn two_nso_lines_or_an_nso_line_and_the_bare_line_reject_the_file() {
        use ServiceId::*;
        let one = "aa = nso, Dev NSO";
        for bad in ["aa = nso, A\nbb = nso, B".to_owned(), format!("eden-nso\n{one}"), format!("{one}\neden-nso"),
                    format!("{one}\n{}\nbb = nso, B", row("cc", 3))] {
            assert!(file_rows(bad.as_bytes()).is_empty(), "{bad:?}");
            assert_eq!(cycle_of(one, &bad), [Nintendo, Pando, OpenSmash], "{bad:?}");
            assert_eq!(cycle_of(&bad, one), [Nintendo, Pando, OpenSmash], "{bad:?}");
        }
    }

    #[test]
    fn a_reload_that_differs_from_the_boot_nso_line_enables_nothing_for_it_and_the_rest_counts() {
        use ServiceId::*;
        let boot = format!("aa = nso, Dev NSO\n{}", row("bb", 2));
        let bb = row("bb", 2);
        // Differing banner, differing token, not in the boot table, kind flipped to opensmash.
        for text in [format!("aa = nso, Other\n{bb}"), format!("ab = nso, Dev NSO\n{bb}"),
                     format!("zz = nso, Dev NSO\n{bb}"), format!("aa = opensmash, Dev NSO, 10.0.0.7, 1, c\n{bb}")] {
            assert_eq!(cycle_of(&boot, &text), [Nintendo, Pando, OpenSmash, File2], "{text:?}");
        }
        // A boot table without an nso line: a reload's nso line enables nothing.
        assert_eq!(cycle_of(&bb, &format!("aa = nso, Dev NSO\n{bb}")), [Nintendo, Pando, OpenSmash, File1]);
        // A boot nso line flipped to opensmash on reload, same token: nothing for either.
        assert_eq!(cycle_of("aa = nso, A", "aa = opensmash, A, 10.0.0.7, 1, c"), [Nintendo, Pando, OpenSmash]);
        // Old files behave as before.
        assert_eq!(cycle_of(&boot, "eden-nso"), [Nintendo, Pando, EdenNso, OpenSmash]);
        assert_eq!(cycle_of(&boot, "opensmash-mock"), [Nintendo, Pando, Internal, OpenSmash]);
        // Omitting the nso line on reload leaves row 1 off.
        assert_eq!(cycle_of(&boot, &bb), [Nintendo, Pando, OpenSmash, File2]);
    }

    #[test]
    fn row_one_shows_the_boot_nso_banner_and_every_other_row_is_unchanged() {
        use ServiceId::*;
        let nso = file_rows(b"aa = nso, Dev NSO");
        assert_eq!(EdenNso.banner_in(&nso), "Dev NSO");
        assert_eq!(EdenNso.log_banner(), "Eden NSO");
        // The nso line's own file row shows it too (as in 2b); no other row changes.
        assert_eq!(File1.banner_in(&nso), "Dev NSO");
        for id in [Nintendo, Pando, Internal, OpenSmash] { assert_eq!(id.banner_in(&nso), id.descriptor().banner); }
        // Later rows: the nso line may be any row.
        let mixed = file_rows(format!("{}\nab = nso, Second\n{}", row("aa", 1), row("cc", 3)).as_bytes());
        assert_eq!(EdenNso.banner_in(&mixed), "Second");
        assert_eq!((File1.banner_in(&mixed), File2.banner_in(&mixed), File3.banner_in(&mixed)),
                   ("aa Online", "Second", "cc Online"));
        // No nso line, no boot table, or a rejected file: the built-in banner.
        for boot in [file_rows(b""), file_rows(row("aa", 1).as_bytes()), file_rows(b"aa = nso, A\nbb = nso, B")] {
            assert_eq!(EdenNso.banner_in(&boot), "Eden NSO");
        }
        // The token is the built-in's whatever the file says.
        assert_eq!(EdenNso.descriptor().token, "eden-nso");
    }

    #[test]
    fn a_rejected_file_or_more_than_four_rows_leaves_the_built_ins_only() {
        use ServiceId::*;
        let five = lines(&["aa", "bb", "cc", "dd", "ee"].map(|t| row(t, 1)));
        assert!(file_rows(five.as_bytes()).is_empty());
        let four = lines(&["aa", "bb", "cc", "dd"].map(|t| row(t, 1)));
        assert_eq!(file_rows(four.as_bytes()).len(), 4);
        // A boot file of five defines nothing, so a later valid file enables nothing from it.
        assert_eq!(cycle_of(&five, &four), [Nintendo, Pando, OpenSmash]);
        // A later file of five is rejected whole, bare tokens and rows alike.
        assert_eq!(cycle_of(&four, &five), [Nintendo, Pando, OpenSmash]);
        assert_eq!(cycle_of(&four, &format!("eden-nso\n{five}")), [Nintendo, Pando, OpenSmash]);
        // Other rejections: unknown bare token, duplicate token, a host name, bad UTF-8, empty line.
        for bad in [format!("{four}\nunknown"), format!("{four}\n{}", row("aa", 2)),
                    format!("{four}\nxx = opensmash, X, lab.example, 1, c"), format!("{four}\n\n"), format!("\n{four}")] {
            assert_eq!(cycle_of(&four, &bad), [Nintendo, Pando, OpenSmash], "{bad:?}");
        }
        assert_eq!(cycle(EnabledServices::read_with(&b"aa = opensmash, A, 10.0.0.7, 1, c\n\xff"[..],
                   &file_rows(b"aa = opensmash, A, 10.0.0.7, 1, c"))), [Nintendo, Pando, OpenSmash]);
        // No boot rows (no file or a rejected one at boot): defining lines enable nothing.
        assert_eq!(cycle_of("", &four), [Nintendo, Pando, OpenSmash]);
        assert_eq!(cycle_of("garbage", &four), [Nintendo, Pando, OpenSmash]);
    }

    #[test]
    fn a_file_row_carries_its_endpoint_text_and_the_boot_table_is_written_once() {
        use ServiceId::*;
        let dir = std::env::temp_dir().join(format!("ssc-boot-table-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("one.txt");
        std::fs::write(&first, "zz-global = opensmash, Global Lab, 10.1.2.3, 4040, ZzCode\neden-nso").unwrap();
        // No other test initialises the global table, so this is its one write.
        assert!(boot_rows().is_empty());
        assert_eq!(File1.banner(), "");
        init_boot_table(&first);
        assert_eq!((File1.banner(), File1.token()), ("Global Lab", "zz-global"));
        assert_eq!(File1.log_banner(), "Private service ready");
        assert_eq!(OpenSmash.log_banner(), OpenSmash.banner());
        let endpoint = File1.endpoint().unwrap();
        assert_eq!((endpoint.host, endpoint.port, endpoint.code), (Ipv4Addr::new(10, 1, 2, 3), 4040, "ZzCode"));
        assert!(File2.endpoint().is_none() && File2.banner().is_empty() && File2.token().is_empty());
        // The reload decides which rows are enabled.
        let same = std::fs::read(&first).unwrap();
        assert_eq!(cycle(EnabledServices::read(&same[..])), [Nintendo, Pando, EdenNso, OpenSmash, File1]);
        // A second init, even with another file, changes nothing.
        let second = dir.join("two.txt");
        std::fs::write(&second, "zz-other = opensmash, Other, 10.9.9.9, 1, c").unwrap();
        assert!(gc_switch(), "on before boot and with a file that does not name it");
        std::fs::write(&second, "zz-other = opensmash, Other, 10.9.9.9, 1, c\ngc-switch-off").unwrap();
        init_boot_table(&second);
        assert!(gc_switch(), "a later file changes nothing");
        assert_eq!((File1.token(), File1.banner()), ("zz-global", "Global Lab"));
        // What the one boot read decides: off only by its own line in an accepted file.
        assert!(!boot_file(b"gc-switch-off").1);
        assert!(!boot_file(b"eden-nso\r\ngc-switch-off\r\n").1);
        for on in [&b""[..], b"eden-nso", b"gc-switch-off\nunknown", b"gc-switch-off\ngc-switch-off",
                   b"gc-switch-off\n\xff"] {
            assert!(boot_file(on).1, "{on:?}");
        }
        assert!(boot_file(b"gc-switch-off").0.is_empty());
        assert_eq!(cycle(EnabledServices::read(&b"zz-other = opensmash, Other, 10.9.9.9, 1, c"[..])), [Nintendo, Pando, OpenSmash]);
        for id in [Nintendo, Pando, EdenNso, Internal, OpenSmash] { assert!(id.endpoint().is_none(), "{id:?}"); }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_journal_token_resolves_by_token_to_its_opensmash_file_row_in_the_given_table() {
        use ServiceId::*;
        let boot = file_rows(format!("{}\nbb = nso, Dev NSO\n{}", row("aa", 1), row("cc", 3)).as_bytes());
        assert_eq!(file_service_in(&boot, "aa"), Some(File1));
        assert_eq!(file_service_in(&boot, "cc"), Some(File3));
        // The nso line's own row, an unknown token, a built-in token and the empty token never resolve.
        for token in ["bb", "zz", "opensmash-mock", "nintendo", ""] {
            assert_eq!(file_service_in(&boot, token), None, "{token:?}");
        }
        // A reordered file moves the row, and the same token follows it.
        let swapped = file_rows(format!("{}\n{}", row("cc", 3), row("aa", 1)).as_bytes());
        assert_eq!((file_service_in(&swapped, "aa"), file_service_in(&swapped, "cc")), (Some(File2), Some(File1)));
        // The same token with another port still names the same row.
        let moved = file_rows(row("aa", 99).as_bytes());
        assert_eq!(file_service_in(&moved, "aa"), Some(File1));
        assert_eq!(file_service_in(&[], "aa"), None);
        assert_eq!(MAX_TOKEN_BYTES, 24);
    }

    #[test]
    fn a_file_rows_image_root_is_its_own_token_folder_and_never_another_services() {
        use ServiceId::*;
        let base = "sd:/ultimate/smash-switch-connect/";
        let boot = file_rows(format!("{}\nbb = nso, Dev NSO\n{}", row("aa", 1), row("cc-d", 3)).as_bytes());
        let root = |id: ServiceId, boot: &[FileRow]| id.image_root_in(boot).map(str::to_owned);
        assert_eq!(root(File1, &boot), Some(format!("{base}file-aa/title")));
        assert_eq!(root(File3, &boot), Some(format!("{base}file-cc-d/title")));
        // The nso line's own row, rows the file did not define, and no table at all have no root.
        assert_eq!((root(File2, &boot), root(File4, &boot), root(File1, &[])), (None, None, None));
        // The built-in folders are untouched by any table.
        for (id, folder) in [(OpenSmash, "opensmash"), (Internal, "opensmash-internal"), (EdenNso, "eden-nso")] {
            assert_eq!(root(id, &boot), Some(format!("{base}{folder}/title")), "{id:?}");
            assert_eq!(root(id, &[]), root(id, &boot), "{id:?}");
        }
        assert_eq!(root(Nintendo, &boot), None);
        assert_eq!(OpenSmash.image_root(), Some("sd:/ultimate/smash-switch-connect/opensmash/title"));
        // Tokens equal to a built-in's folder name still land under the `file-` prefix.
        let named = |t: &str| format!("{t} = opensmash, Lab, 10.0.0.7, 1, Code");
        let clash = file_rows(format!("{}\n{}", named("opensmash"), named("opensmash-internal")).as_bytes());
        assert_eq!(clash.len(), 2);
        let mut roots: Vec<_> = [File1, File2].iter().chain([OpenSmash, Internal, EdenNso].iter())
            .map(|id| root(*id, &clash).unwrap()).collect();
        roots.sort();
        roots.dedup();
        assert_eq!(roots.len(), 5);
        // Every file row folder is `file-` plus a path-safe token.
        for text in &roots[..] {
            let folder = text.strip_prefix(base).and_then(|rest| rest.strip_suffix("/title")).unwrap();
            assert!(folder.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'), "{folder}");
        }
        // A reordered file moves the row; the token keeps its folder. A changed port keeps it too.
        let swapped = file_rows(format!("{}\n{}", row("cc-d", 3), row("aa", 1)).as_bytes());
        assert_eq!(root(File2, &swapped), root(File1, &boot));
        let moved = file_rows(row("aa", 99).as_bytes());
        assert_eq!(root(File1, &moved), root(File1, &boot));
        // The longest token fits the folder name.
        let long = "a".repeat(MAX_TOKEN_BYTES);
        let longest = file_rows(named(&long).as_bytes());
        assert_eq!(root(File1, &longest), Some(format!("{base}file-{long}/title")));
    }

    #[test]
    fn the_tcp_redirect_capability_is_opensmash_kind_private_and_has_a_writer() {
        use ServiceId::*;
        for (id, passes) in [(Nintendo, false), (EdenNso, false), (Internal, true), (OpenSmash, true),
                             (File1, true), (File2, true), (File3, true), (File4, true)] {
            assert_eq!(id.opensmash_compatible(), passes, "{id:?}");
        }
        // The same answer as the id list it replaces, for the four rows that list covered.
        for id in [Nintendo, Pando, EdenNso, Internal, OpenSmash] {
            assert_eq!(id.opensmash_compatible(), matches!(id, Internal | OpenSmash), "{id:?}");
        }
        // The settings fixture serves the mock and every file row, and nothing else.
        let fixture: Vec<_> = SERVICES.iter().filter(|row| row.fixture_settings).map(|row| row.id).collect();
        assert_eq!(fixture, [Internal, File1, File2, File3, File4]);
    }

    #[test]
    fn a_file_row_uses_the_mock_rows_default_image_and_built_ins_keep_theirs() {
        use ServiceId::*;
        let default = |id: ServiceId| id.default_image();
        let mock = Some("sd:/ultimate/smash-switch-connect/opensmash-internal/default-13.0.5.zst");
        for id in [Internal, File1, File2, File3, File4] { assert_eq!(default(id), mock, "{id:?}"); }
        assert_eq!(default(OpenSmash), Some("sd:/ultimate/smash-switch-connect/opensmash/default-13.0.5.zst"));
        assert_eq!(default(EdenNso), Some("sd:/ultimate/smash-switch-connect/eden-nso/default-13.0.5.zst"));
        assert_eq!(default(Nintendo), None);
    }

    #[test]
    fn the_boot_table_rows_hold_the_fields_of_their_defining_lines() {
        let rows = file_rows(b"aa = opensmash, Lab A, 192.168.1.2, 7, CodeA\nbb = nso, Dev NSO");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], FileRow::new("aa", "Lab A",
            FileKind::OpenSmash { host: Ipv4Addr::new(192, 168, 1, 2), port: 7, code: "CodeA".into() }));
        assert_eq!(rows[1], FileRow::new("bb", "Dev NSO", FileKind::Nso));
        assert_eq!((rows[0].enabled_bit(0), rows[1].enabled_bit(1)), (0b0010_0000, 0b0000_0010));
    }

    // ---- Pando (stage P1) ----

    #[test]
    fn pando_is_private_with_companion_writer() {
        let d = ServiceId::Pando.descriptor();
        assert_eq!((d.id, d.kind, d.origin), (ServiceId::Pando, ServiceKind::Stock, Origin::BuiltIn));
        assert_eq!((ServiceId::Pando.token(), ServiceId::Pando.banner()), ("pando", "Pando Online"));
        assert!(d.private && private_writer(ServiceId::Pando) == Some(PrivateWriter::Companion));
        assert!(!ServiceId::Pando.opensmash_compatible());
        assert!(!d.solo && !d.battle_arenas && !d.rating && !d.local_rooms && !d.solo_preferences && !d.fixture_settings);
        let storage = d.storage.as_ref().unwrap();
        assert_eq!(storage.folder, "sd:/ultimate/smash-switch-connect/pando");
        assert_eq!(storage.image_root, "sd:/ultimate/smash-switch-connect/pando/title");
        assert_eq!((d.journal, d.fingerprint_tag, d.image_scope), (Journal::Tagged(3), Some(3), ImageScope::None));
        assert!(EnabledServices::default().includes(ServiceId::Pando));
        assert!(!ServiceId::Pando.is_file_row() && ServiceId::Pando.endpoint().is_none());
    }

    #[test]
    fn journal_tags_fingerprint_bytes_folders_and_tokens_are_unique() {
        for (i, a) in SERVICES.iter().enumerate() {
            for b in &SERVICES[i + 1..] {
                if let (Journal::Tagged(x), Journal::Tagged(y)) = (a.journal, b.journal) { assert_ne!(x, y, "{:?} {:?}", a.id, b.id); }
                if a.fingerprint_tag.is_some() { assert_ne!(a.fingerprint_tag, b.fingerprint_tag, "{:?} {:?}", a.id, b.id); }
                if let (Some(x), Some(y)) = (&a.storage, &b.storage) { assert_ne!(x.folder, y.folder); }
                if !a.token.is_empty() { assert_ne!(a.token, b.token); }
            }
        }
    }

    /// Was `one_press_from_nintendo_lands_on_pando_and_the_next_on_opensmash_with_or_without_development_rows`:
    /// the picker offers OpenSmash and Pando first, with or without development rows.
    #[test]
    fn the_picker_offers_opensmash_and_pando_first_with_or_without_development_rows() {
        use ServiceId::*;
        for bytes in [&b""[..], b"opensmash-mock", b"eden-nso", b"opensmash-mock\neden-nso",
                      b"aa = opensmash, A, 10.0.0.7, 1, c", b"pando", b"pando\nnintendo"] {
            let set = EnabledServices::read_with(bytes, &file_rows(bytes));
            let offered = selection::Offered::of(set);
            assert_eq!(offered.as_slice()[..2], [OpenSmash, Pando], "{bytes:?}");
            assert_eq!(offered.as_slice().last(), Some(&Nintendo), "{bytes:?}");
        }
        // A defining line cannot take the built-in token.
        assert_eq!(cycle(EnabledServices::read(&b"pando = opensmash, P, 10.0.0.7, 1, c"[..])), [Nintendo, Pando, OpenSmash]);
    }

    /// Was `the_cycle_lists_every_row_once_and_starts_at_nintendo`: the listing order of these
    /// tests holds every row once.
    #[test]
    fn the_listing_order_holds_every_row_once() {
        assert_eq!(ORDER[0], ServiceId::Nintendo);
        for entry in &SERVICES { assert_eq!(ORDER.iter().filter(|id| **id == entry.id).count(), 1, "{:?}", entry.id); }
    }
}
