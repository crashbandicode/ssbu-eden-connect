//! A visit can span many committed saves. Its outstanding intent survives process death.
use super::{Binding, Opened, image_root, recovery};
use crate::relay::quickplay::service::{Journal, MAX_TOKEN_BYTES};
use crate::https::store::sync_directory;
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

mod job;
pub(crate) use job::{ImageBuffers, NativeWrite, RESULT_OFFSET};

use super::super::profile::PENDING;

// Shared between accounts. An abandoned visit must also close a different account's entry.
#[cfg(target_os = "switch")]
pub(crate) fn before_private_selection() -> io::Result<()> {
    available(Path::new(PENDING.to_str().unwrap()))
}

#[cfg(target_os = "switch")]
pub(crate) fn recover_cold() -> io::Result<()> {
    recovery::on_boot(Path::new(PENDING.to_str().unwrap()), image_root)
}

fn available(path: &Path) -> io::Result<()> {
    if path.try_exists()? {
        Err(io::ErrorKind::Interrupted.into())
    } else {
        Ok(())
    }
}

fn fingerprint(binding: Binding) -> [u8; 32] {
    let mut material = [0u8; 55];
    material[..32].copy_from_slice(&binding.scope);
    material[32..40].copy_from_slice(&binding.visit.admission.get().to_le_bytes());
    material[40..48].copy_from_slice(&binding.attempt);
    material[48..52].copy_from_slice(&binding.endpoint.ip().octets());
    material[52..54].copy_from_slice(&binding.endpoint.port().to_be_bytes());
    let service = binding.service.service;
    if service.descriptor().journal == Journal::Token {
        return token_fingerprint(&material[..54], service.token().as_bytes());
    }
    let Some(tag) = service.descriptor().fingerprint_tag else {
        return super::digest(&material[..54]);
    };
    material[54] = tag;
    super::digest(&material)
}

/// A file row's variant: marker 0xF0, then the row's token. The marker is no service tag and the
/// material is longer than the tagged form, so no built-in's fingerprint can equal it, and two
/// rows with different tokens never share one.
fn token_fingerprint(base: &[u8], token: &[u8]) -> [u8; 32] {
    let mut keyed = [0u8; 55 + MAX_TOKEN_BYTES];
    keyed[..54].copy_from_slice(&base[..54]);
    keyed[54] = 0xF0;
    let len = token.len().min(MAX_TOKEN_BYTES);
    keyed[55..55 + len].copy_from_slice(&token[..len]);
    super::digest(&keyed[..55 + len])
}

pub(crate) struct ReservedVisit<'a> {
    image: Option<Opened>,
    destination: std::ffi::CString,
    intent: &'a Path,
    fresh: bool,
    pending_write: Option<job::QueuedWrite>,
}

impl ReservedVisit<'static> {
    pub(crate) fn begin(
        binding: Binding,
        staging: &mut [u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<Self> {
        Self::begin_at(
            binding,
            Path::new(PENDING.to_str().unwrap()),
            image_root(binding.service.service)?,
            &current,
            || Opened::open(binding, staging, &current),
        )
    }
}

impl<'a> ReservedVisit<'a> {
    pub(super) fn begin_at(
        binding: Binding,
        intent: &'a Path,
        base: &Path,
        current: impl Fn() -> Option<Binding>,
        open: impl FnOnce() -> io::Result<Opened>,
    ) -> io::Result<Self> {
        binding.check(current())?;
        // Reserve before hydration. Another attempt cannot commit between reading and attaching.
        let fresh = !binding.directory(base).try_exists()?;
        let fingerprint = fingerprint(binding);
        let mut record = [0; recovery::TOKEN_RECORD_SIZE];
        let entry = recovery::visit_record(
            binding.service.service, &binding.scope, &fingerprint, fresh, &mut record,
        )?;
        recovery::publish_record(intent, entry)?;
        binding.check(current())?;
        let image = open()?;
        binding.check(Some(image.binding))?;
        binding.check(current())?;
        let mut destination = vec![0; 72];
        destination[..7].copy_from_slice(b"sscqp:/");
        crate::https::login::hex_state(&fingerprint, &mut destination[7..71]);
        // Fixed non-NUL prefix, 64 ASCII hex digits, and exactly one trailing NUL.
        let destination = unsafe { std::ffi::CString::from_vec_with_nul_unchecked(destination) };
        Ok(Self {
            image: Some(image),
            destination,
            intent,
            fresh,
            pending_write: None,
        })
    }

    pub(crate) fn has_image(&self) -> bool {
        self.image.as_ref().is_some_and(Opened::has_image)
    }

    /// First use is a new private commit. Reopen the durable result through the
    /// same envelope validator used on subsequent visits, before publishing RAM.
    pub(super) fn initialize_missing(
        &mut self,
        binding: Binding,
        staging: &mut [u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<()> {
        let image = self.image.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        if image.has_image() { return Err(io::ErrorKind::AlreadyExists.into()); }
        image.commit(binding, staging, &current)?;
        let base = image.root.parent().ok_or(io::ErrorKind::InvalidData)?;
        let verified = Opened::open_at(base, binding, staging, current)?;
        if verified.previous.is_none() || verified.previous != image.previous {
            return Err(io::ErrorKind::InvalidData.into());
        }
        *image = verified;
        Ok(())
    }

    /// The title copies this logical leaf into its own queue node. The worker never
    /// opens it on the SDK. A recycled staging pointer cannot identify a new visit.
    pub(crate) fn job_destination(&self) -> &std::ffi::CStr {
        &self.destination
    }

    fn commit(
        &mut self,
        origin: Binding,
        bytes: &[u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<()> {
        self.image
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected)?
            .commit(origin, bytes, current)
    }

    /// Called by the serialized owner after its final job, with the two independent retirements.
    pub(crate) fn finish(
        &mut self,
        retired_view: Binding,
        retired_transport: Binding,
    ) -> io::Result<()> {
        let image = self.image.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        if self.pending_write.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        image.binding.check(Some(retired_view))?;
        image.binding.check(Some(retired_transport))?;
        if image.uncertain {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut f = File::open(self.intent)?;
        let mut record = [0; recovery::TOKEN_RECORD_SIZE];
        let expected = recovery::visit_record(
            image.binding.service.service, &image.binding.scope,
            &fingerprint(image.binding), self.fresh, &mut record,
        )?;
        if f.metadata()?.len() != expected.len() as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut actual = [0; recovery::TOKEN_RECORD_SIZE];
        let actual = &mut actual[..expected.len()];
        f.read_exact(actual)?;
        if &*actual != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        drop(f);
        // Once both owners have retired this handle can no longer submit a write,
        // even if clearing or syncing the directory reports an I/O failure.
        self.image.take();
        fs::remove_file(self.intent)?;
        sync_directory(self.intent.parent().ok_or(io::ErrorKind::InvalidInput)?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{IMAGE_SIZE, NativeProfile};
    use super::*;
    use crate::relay::quickplay::service::{BoundService, ServiceId};
    use std::{
        cell::Cell,
        net::{Ipv4Addr, SocketAddrV4},
    };

    #[test]
    fn the_save_fingerprint_variant_belongs_to_each_builtin_service() {
        let base = Binding {
            service: BoundService { service: ServiceId::OpenSmash, generation: std::num::NonZeroU32::new(7).unwrap() },
            scope: [1; 32],
            endpoint: SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 1234),
            visit: NativeProfile::visit(7).unwrap(),
            attempt: [2; 8],
        };
        let mut material = [0u8; 55];
        material[..32].copy_from_slice(&base.scope);
        material[32..40].copy_from_slice(&base.visit.admission.get().to_le_bytes());
        material[40..48].copy_from_slice(&base.attempt);
        material[48..52].copy_from_slice(&[10, 1, 2, 3]);
        material[52..54].copy_from_slice(&1234u16.to_be_bytes());
        assert_eq!(fingerprint(base), super::super::digest(&material[..54]));
        for (id, tag) in [(ServiceId::Nintendo, 0), (ServiceId::EdenNso, 1), (ServiceId::Internal, 2)] {
            material[54] = tag;
            let other = Binding { service: BoundService { service: id, ..base.service }, ..base };
            assert_eq!(fingerprint(other), super::super::digest(&material), "{id:?}");
        }
    }
    #[test]
    fn a_file_rows_fingerprint_is_keyed_by_its_token_and_matches_no_built_in_form() {
        let digest = super::super::digest;
        let base = [7u8; 54];
        let one = token_fingerprint(&base, b"aa");
        assert_eq!(one, token_fingerprint(&base, b"aa"));
        for other in [&b"ab"[..], b"aa-", b"a", b""] {
            assert_ne!(one, token_fingerprint(&base, other), "{other:?}");
        }
        assert_ne!(one, token_fingerprint(&[8u8; 54], b"aa"));
        let longest = [b'z'; MAX_TOKEN_BYTES];
        assert_ne!(token_fingerprint(&base, &longest), token_fingerprint(&base, &longest[1..]));
        // Not the untagged form, and not any tagged form.
        let mut material = [7u8; 55];
        assert_ne!(one, digest(&material[..54]));
        for tag in 0..=255u8 {
            material[54] = tag;
            assert_ne!(one, digest(&material), "{tag}");
        }
        // Through `fingerprint`: a file row differs from every built-in for the same binding.
        let bound = |service| Binding {
            service: BoundService { service, generation: std::num::NonZeroU32::new(7).unwrap() },
            scope: [1; 32],
            endpoint: SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 1234),
            visit: NativeProfile::visit(7).unwrap(),
            attempt: [2; 8],
        };
        for built_in in [ServiceId::Nintendo, ServiceId::EdenNso, ServiceId::Internal, ServiceId::OpenSmash] {
            assert_ne!(fingerprint(bound(ServiceId::File1)), fingerprint(bound(built_in)), "{built_in:?}");
        }
        assert_eq!(fingerprint(bound(ServiceId::File1)), fingerprint(bound(ServiceId::File1)));
    }
    #[test]
    fn neutral_reservation_precedes_reads_and_survives_a_committed_save_until_both_owners_retire() {
        let temp = std::env::temp_dir().join(format!("ssc-visit-fence-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let intent = temp.join("transition");
        let root = temp.join("private");
        let a = Binding {
            service: BoundService {
                service: ServiceId::OpenSmash,
                generation: std::num::NonZeroU32::new(7).unwrap(),
            },
            scope: [1; 32],
            endpoint: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234),
            visit: NativeProfile::visit(7).unwrap(),
            attempt: [2; 8],
        };
        let denied = ReservedVisit::begin(a, &mut [], || None);
        assert!(matches!(denied, Err(ref e) if e.kind() == io::ErrorKind::PermissionDenied));
        let next = Binding {
            attempt: [3; 8],
            ..a
        };
        let different_account = Binding {
            scope: [9; 32],
            ..a
        };
        let current = Cell::new(Some(a));
        let mut scratch = vec![0; IMAGE_SIZE];
        let mut visit = ReservedVisit::begin_at(
            a,
            &intent,
            &root,
            || current.get(),
            || {
                assert!(available(&intent).is_err());
                Opened::open_at(&root, a, &mut scratch, || current.get())
            },
        )
        .unwrap();
        assert!(!visit.has_image());
        for other in [next, different_account] {
            assert!(
                ReservedVisit::begin_at(
                    other,
                    &intent,
                    &root,
                    || Some(other),
                    || panic!("another attempt opened storage")
                )
                .is_err()
            );
        }
        scratch[..4].copy_from_slice(&(IMAGE_SIZE as u32).to_le_bytes());
        scratch[4..8].copy_from_slice(&0x1b_u32.to_le_bytes());
        let staging = scratch.as_ptr() as usize;
        let working = staging.checked_sub(0x1000000).unwrap();
        assert!(ImageBuffers::new(staging, staging + 16).is_err());
        let buffers = ImageBuffers::new(working, staging).unwrap();
        let result = working + 0x5b4b18;
        let path = visit.job_destination().to_owned();
        let original = NativeWrite {
            buffer: staging + 60,
            offset: 60,
            size: 4,
            result,
        };
        for wrong in [
            NativeWrite {
                offset: usize::MAX,
                ..original
            },
            NativeWrite {
                result: result + 4,
                ..original
            },
            NativeWrite {
                buffer: staging,
                ..original
            },
        ] {
            assert!(visit.submit_write(buffers, wrong).is_err());
        }
        assert_eq!(visit.submit_write(buffers, original).unwrap(), path.as_c_str());
        assert!(visit.write_dispatched(c"save:/save_data/system_data.bin", original, &scratch, || Some(a)).is_err());
        assert!(visit.submit_write(buffers, original).is_err());
        assert!(visit.finish(a, a).is_err());
        assert!(!visit.write_retired(result, a, true, true));
        assert!(
            visit
                .write_dispatched(
                    &path,
                    NativeWrite {
                        size: 8,
                        ..original
                    },
                    &scratch,
                    || Some(a)
                )
                .is_err()
        );
        // The node owns its copy of the destination bytes and borrows the original staging span.
        let copied = path.clone();
        assert!(
            visit
                .write_dispatched(&copied, original, &scratch, || Some(next))
                .is_err()
        );
        visit
            .write_dispatched(&copied, original, &scratch, || current.get())
            .unwrap();
        assert!(
            visit
                .write_dispatched(&copied, original, &scratch, || current.get())
                .is_err()
        );
        assert!(!visit.write_retired(result, next, true, true));
        assert!(!visit.write_retired(result, a, false, true));
        assert!(!visit.write_retired(result, a, true, false));
        assert!(visit.finish(a, a).is_err());
        assert!(visit.write_retired(result, a, true, true));
        assert!(available(&intent).is_err());
        assert!(visit.finish(next, a).is_err());
        assert!(visit.finish(a, next).is_err());
        assert!(available(&intent).is_err());
        visit.finish(a, a).unwrap();
        assert!(available(&intent).is_ok());
        assert!(visit.commit(a, &scratch, || current.get()).is_err());

        current.set(Some(next));
        let interrupted = ReservedVisit::begin_at(
            next,
            &intent,
            &root,
            || current.get(),
            || Opened::open_at(&root, next, &mut scratch, || current.get()),
        )
        .unwrap();
        assert!(interrupted.has_image());
        drop(interrupted);
        assert!(available(&intent).is_err());
        assert!(
            ReservedVisit::begin_at(
                a,
                &intent,
                &root,
                || Some(a),
                || panic!("restart reopened storage")
            )
            .is_err()
        );
        fs::remove_dir_all(temp).unwrap();
    }
}
