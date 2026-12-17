//! Remembered native Solo preferences are separate for each OpenSmash service.
use super::service::{BoundService, ServiceId};
use crate::https::Scratch;
use crate::relay::official::{partition, Choice, Region};
use std::{fs::{self, File}, io::{self, Write}, path::Path};

const FILE: &str = "solo-lobby.bin";
const STAGED: &str = "solo-lobby.next";
const HEADER: usize = 7;
const MAX_CODE: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    InternalEndpoint,
    Regional(Choice),
}

impl Destination {
    pub(crate) fn initial(service: ServiceId) -> io::Result<Self> {
        match service {
            ServiceId::Internal => Ok(Self::InternalEndpoint),
            ServiceId::OpenSmash => Ok(Self::Regional(Choice::Auto)),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    fn service(self) -> ServiceId {
        match self {
            Self::InternalEndpoint => ServiceId::Internal,
            Self::Regional(_) => ServiceId::OpenSmash,
        }
    }
}

pub(crate) struct Preferences {
    region: Destination,
    code: Option<String>,
}

impl Preferences {
    pub(crate) fn new(region: Destination, code: Option<String>) -> Result<Self, &'static str> {
        let value = Self { region, code };
        if let Some(code) = value.code.as_deref() {
            partition(code, false)?;
        }
        Ok(value)
    }

    pub(crate) fn fields(&self) -> (Destination, Option<&str>) {
        (self.region, self.code.as_deref())
    }

    /// Move the masked value to the settings editor without another plaintext copy.
    pub(crate) fn take_code(&mut self) -> Option<String> {
        self.code.take()
    }

    fn header(&self) -> [u8; HEADER] {
        let region = match self.region {
            Destination::InternalEndpoint => 4,
            Destination::Regional(Choice::Auto) => 0,
            Destination::Regional(Choice::Fixed(Region::Europe)) => 1,
            Destination::Regional(Choice::Fixed(Region::NorthAmericaEast)) => 2,
            Destination::Regional(Choice::Fixed(Region::SouthAmerica)) => 3,
        };
        let len = self.code.as_ref().map_or(0, String::len) as u8;
        [b'S', b'S', b'Q', 1, region, u8::from(self.code.is_some()), len]
    }

    fn read(mut file: File, service: ServiceId) -> io::Result<Self> {
        let record = Scratch::read_limited(&mut file, HEADER + MAX_CODE + 1)?;
        let bytes = record.bytes();
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let (header, data) = bytes.split_at_checked(HEADER).ok_or_else(invalid)?;
        if &header[..4] != b"SSQ\x01" || data.len() != usize::from(header[6]) || data.len() > MAX_CODE {
            return Err(invalid());
        }
        let region = match header[4] {
            0 => Destination::Regional(Choice::Auto),
            4 => Destination::InternalEndpoint,
            1 => Destination::Regional(Choice::Fixed(Region::Europe)),
            2 => Destination::Regional(Choice::Fixed(Region::NorthAmericaEast)),
            3 => Destination::Regional(Choice::Fixed(Region::SouthAmerica)),
            _ => return Err(invalid()),
        };
        if region.service() != service { return Err(invalid()); }
        let code = match header[5] {
            0 if data.is_empty() => None,
            1 => Some(std::str::from_utf8(data).map_err(|_| invalid())?.to_owned()),
            _ => return Err(invalid()),
        };
        Self::new(region, code).map_err(|_| invalid())
    }

    fn load(root: &Path, service: ServiceId) -> io::Result<Option<Self>> {
        let live = root.join(FILE);
        if file_exists(&live)? {
            return Self::read(File::open(live)?, service).map(Some);
        }
        // SDMC renames require an empty destination. Recover the staged selection
        // if the writer was interrupted after removing the old live file.
        let staged = root.join(STAGED);
        if !file_exists(&staged)? { return Ok(None); }
        let value = Self::read(File::open(&staged)?, service)?;
        fs::rename(staged, live)?;
        Ok(Some(value))
    }

    /// Only the editor handles these service-side files, including admission reads.
    fn write(&self, root: &Path) -> io::Result<()> {
        fs::create_dir_all(root)?;
        let live = root.join(FILE);
        let staged = root.join(STAGED);
        {
            let mut out = File::create(&staged)?;
            out.write_all(&self.header())?;
            if let Some(code) = &self.code { out.write_all(code.as_bytes())?; }
            out.sync_all()?;
        }
        match fs::remove_file(&live) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        fs::rename(staged, live)
    }

    pub(crate) fn save(&self, service: ServiceId) -> io::Result<()> {
        if self.region.service() != service { return Err(io::ErrorKind::PermissionDenied.into()); }
        self.write(service_root(service)?)
    }

    pub(crate) fn remembered(service: ServiceId) -> io::Result<Option<Self>> {
        Self::load(service_root(service)?, service)
    }
}

impl Drop for Preferences {
    fn drop(&mut self) {
        if let Some(code) = &mut self.code { crate::account::erase(code); }
    }
}

#[cfg(target_os = "switch")]
fn file_exists(path: &Path) -> io::Result<bool> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    crate::runtime::entry_exists(&path)
}

#[cfg(not(target_os = "switch"))]
fn file_exists(path: &Path) -> io::Result<bool> { path.try_exists() }

fn service_root(service: ServiceId) -> io::Result<&'static Path> {
    match service {
        ServiceId::Internal => Ok(Path::new("sd:/ultimate/smash-switch-connect/opensmash-internal")),
        ServiceId::OpenSmash => Ok(Path::new("sd:/ultimate/smash-switch-connect/opensmash")),
        _ => Err(io::ErrorKind::PermissionDenied.into()),
    }
}

pub(crate) struct SoloSelection {
    owner: BoundService,
    preferences: Preferences,
}

impl SoloSelection {
    pub(crate) fn load(owner: BoundService) -> io::Result<Option<Self>> {
        Ok(Preferences::remembered(owner.service)?.map(|preferences| Self { owner, preferences }))
    }

    pub(crate) fn for_owner(&self, current: Option<BoundService>) -> Result<(Destination, Option<&str>), &'static str> {
        if current != Some(self.owner) { return Err("Quickplay selection closed"); }
        Ok(self.preferences.fields())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::official::Region;
    use std::num::NonZeroU32;

    fn bound(service: ServiceId, generation: u32) -> BoundService {
        BoundService { service, generation: NonZeroU32::new(generation).unwrap() }
    }

    #[test]
    fn solo_preference_roots_are_pinned_for_the_builtin_services() {
        assert_eq!(service_root(ServiceId::Internal).unwrap(),
                   Path::new("sd:/ultimate/smash-switch-connect/opensmash-internal"));
        assert_eq!(service_root(ServiceId::OpenSmash).unwrap(),
                   Path::new("sd:/ultimate/smash-switch-connect/opensmash"));
        for id in [ServiceId::Nintendo, ServiceId::EdenNso] {
            assert_eq!(service_root(id).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
    #[test]
    fn solo_selection_requires_the_originating_service_and_generation() {
        let owner = bound(ServiceId::OpenSmash, 7);
        let preferences = Preferences::new(Destination::Regional(Choice::Fixed(Region::Europe)), Some("x".repeat(32))).unwrap();
        let selection = SoloSelection { owner, preferences };
        let (region, code) = selection.for_owner(Some(owner)).unwrap();
        assert!(region == Destination::Regional(Choice::Fixed(Region::Europe)));
        assert!(code.is_some_and(|text| text.len() == 32));
        for retired in [None, Some(bound(ServiceId::Internal, 7)), Some(bound(ServiceId::OpenSmash, 8))] {
            assert!(selection.for_owner(retired).is_err());
        }
    }

    #[test]
    fn private_solo_rejects_invalid_input_without_a_public_fallback() {
        for invalid in [String::new(), "x".repeat(33), String::from("smash"), String::from('\0')] {
            assert!(Preferences::new(Destination::Regional(Choice::Auto), Some(invalid)).is_err());
        }
        assert!(Preferences::new(Destination::Regional(Choice::Auto), None).unwrap().fields().1.is_none());
        for service in [ServiceId::Nintendo, ServiceId::EdenNso] {
            assert!(SoloSelection::load(bound(service, 8)).is_err());
        }
    }
    #[test]
    fn remembered_lobby_recovers_the_selected_record_and_refuses_a_damaged_one() {
        let tmp = std::env::temp_dir().join(format!("ssc-solo-settings-{}", std::process::id()));
        let root = tmp.as_path();
        fs::create_dir(&tmp).unwrap();
        assert!(Preferences::load(root, ServiceId::OpenSmash).unwrap().is_none());
        let selection = Preferences::new(Destination::Regional(Choice::Fixed(Region::SouthAmerica)), Some("x".repeat(32))).unwrap();
        selection.write(root).unwrap();
        assert!(Preferences::load(root, ServiceId::Internal).is_err());
        assert!(Destination::initial(ServiceId::Internal).unwrap() == Destination::InternalEndpoint);
        assert!(Destination::initial(ServiceId::OpenSmash).unwrap() == Destination::Regional(Choice::Auto));
        fs::rename(root.join(FILE), root.join(STAGED)).unwrap();
        let mut recovered = Preferences::load(root, ServiceId::OpenSmash).unwrap().unwrap();
        assert!(recovered.fields() == selection.fields());
        assert!(recovered.take_code().is_some());
        let public = Preferences::new(Destination::Regional(Choice::Fixed(Region::NorthAmericaEast)), None).unwrap();
        public.write(root).unwrap();
        assert!(Preferences::load(root, ServiceId::OpenSmash).unwrap().unwrap().fields() == public.fields());
        assert!(public.save(ServiceId::Nintendo).is_err());
        assert!(service_root(ServiceId::OpenSmash).unwrap() != service_root(ServiceId::Internal).unwrap());

        let header = selection.header();
        for end in 0..=header.len() {
            fs::write(root.join(FILE), &header[..end]).unwrap();
            assert!(Preferences::load(root, ServiceId::OpenSmash).is_err());
        }
        let mut invalid = public.header();
        invalid[5] = 1;
        fs::write(root.join(FILE), invalid).unwrap();
        assert!(Preferences::load(root, ServiceId::OpenSmash).is_err());
        fs::rename(root.join(FILE), root.join(STAGED)).unwrap();
        assert!(Preferences::load(root, ServiceId::OpenSmash).is_err());
        fs::remove_dir_all(root).unwrap();
    }

}
