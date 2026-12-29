//! Durable private title image on its serialized file worker. No native title mount.
use super::{
    invalid, profile::NativeProfile, service::{BoundService, ServiceId}, NativeRelay, Nonce,
    OnlineMode, Visit,
};
use crate::https::store::{digest, remove, reserve, sync_directory};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

pub(crate) const IMAGE_SIZE: usize = 0x5b4af8;
fn image_root(service: ServiceId) -> io::Result<&'static Path> {
    let root = service.image_root()
        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    Ok(Path::new(root))
}
const MAGIC: &[u8; 8] = b"SSCQPS01";
type Header = [u8; 72];

/// Disk records retain the scoped digest and journal service. The attempt is memory-only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    service: BoundService,
    scope: [u8; 32],
    endpoint: SocketAddrV4,
    visit: Visit,
    attempt: Nonce,
}

impl<S> NativeRelay<S> {
    /// Mint on the prepared OpenSmash relay before transferring its socket to the lease worker.
    pub(crate) fn private_image_binding(
        &self,
        service: BoundService,
        mode: OnlineMode,
    ) -> io::Result<Binding> {
        self.check_installation(mode)?;
        let key = self.visit.admission.get();
        if key != u64::from(service.generation.get())
            || NativeProfile::visit(key) != Some(self.visit)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let connection = self
            .connection
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?;
        Ok(Binding {
            service,
            scope: self
                .identity
                .as_ref()
                .ok_or(io::ErrorKind::NotFound)?
                .image_scope(service.service)?,
            endpoint: connection.endpoint(),
            visit: self.visit,
            attempt: connection.attempt().ok_or_else(invalid)?,
        })
    }
}

impl Binding {
    /// The fixed provider supplies the same scoped identity, endpoint, visit
    /// and per-attempt nonce consumed by the existing image store and journal.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn companion(
        verified: &super::eden_nso::Admitted, seat: std::num::NonZeroU32, attempt: Nonce,
    ) -> io::Result<Self> {
        let service = verified.owner();
        if service.service != ServiceId::EdenNso { return Err(invalid()); }
        let visit = NativeProfile::visit(u64::from(service.generation.get())).ok_or_else(invalid)?;
        let encoded = u64::from(seat.get()).to_le_bytes();
        let input = crate::https::Scratch::concat(&[b"SSC/Eden-NSO/title-image/v1", &encoded]);
        Ok(Self { service, scope: digest(input.bytes()), endpoint: verified.auth_listener().ok_or_else(invalid)?,
            visit, attempt })
    }

    /// A Pando visit: the scope is the Pando account (`pid` from `/api/me`), the endpoint the
    /// visit's auth route (port 443), the visit that of the bound service's key.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn pando(service: BoundService, pid: u64, auth: std::net::Ipv4Addr, attempt: Nonce) -> io::Result<Self> {
        if service.service != ServiceId::Pando || pid == 0 || auth.is_unspecified() { return Err(invalid()); }
        let visit = NativeProfile::visit(u64::from(service.generation.get())).ok_or_else(invalid)?;
        let input = crate::https::Scratch::concat(&[b"SSC/Pando/title-image/v1", &pid.to_le_bytes()]);
        Ok(Self { service, scope: digest(input.bytes()), endpoint: SocketAddrV4::new(auth, 443), visit, attempt })
    }

    #[cfg(target_os = "switch")]
    pub(crate) fn owner(self) -> u64 { u64::from(self.service.generation.get()) }

    #[cfg(target_os = "switch")]
    pub(crate) fn service(self) -> BoundService { self.service }
    /// The signed-in account's scope this binding stores under.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn scope(self) -> [u8; 32] { self.scope }

    fn directory(&self, base: &Path) -> PathBuf {
        scope_directory(&self.scope, base)
    }

    fn check(&self, current: Option<Self>) -> io::Result<()> {
        if current == Some(*self) {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
}

fn scope_directory(scope: &[u8; 32], base: &Path) -> PathBuf {
    let mut name = [0; 64];
    crate::https::login::hex_state(scope, &mut name);
    // hex_state writes only ASCII digits and lowercase a-f.
    base.join(unsafe { std::str::from_utf8_unchecked(&name) })
}

fn image_header(scope: &[u8; 32], image: &[u8]) -> io::Result<Header> {
    if image.len() != IMAGE_SIZE
        || image[..4] != (IMAGE_SIZE as u32).to_le_bytes()
        || image[4..8] != 0x1b_u32.to_le_bytes()
    {
        return Err(invalid());
    }
    let mut h = [0; 72];
    h[..8].copy_from_slice(MAGIC);
    h[8..40].copy_from_slice(scope);
    h[40..].copy_from_slice(&digest(image));
    Ok(h)
}

fn read_header(live: &Path) -> io::Result<Option<(File, Header)>> {
    // Switch read-only open reports Other for a missing entry. Metadata distinguishes absence.
    if !live.try_exists()? {
        return Ok(None);
    }
    let mut f = File::open(live)?;
    let mut header = [0; 72];
    if f.metadata()?.len() != (header.len() + IMAGE_SIZE) as u64 {
        return Err(invalid());
    }
    f.read_exact(&mut header)?;
    Ok(Some((f, header)))
}

fn verified_image(path: &Path, scope: &[u8; 32], bytes: &mut [u8]) -> io::Result<Option<Header>> {
    let Some((mut file, header)) = read_header(path)? else { return Ok(None) };
    if header[..8] != MAGIC[..] || header[8..40] != *scope {
        return Err(invalid());
    }
    file.read_exact(bytes)?;
    if header != image_header(scope, bytes)? {
        return Err(invalid());
    }
    Ok(Some(header))
}

fn write_record(path: &Path, header: &[u8], bytes: &[u8]) -> io::Result<()> {
    let mut f = reserve(path, header.len() + bytes.len())?;
    f.write_all(header)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    sync_directory(path.parent().unwrap())
}

/// Move this authority to the disk worker. The native staging buffer is supplied by its owner.
pub(crate) struct Opened {
    binding: Binding,
    root: PathBuf,
    previous: Option<Header>,
    uncertain: bool,
}

impl Opened {
    pub(crate) fn open(
        binding: Binding,
        staging: &mut [u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<Self> {
        Self::open_reserved(image_root(binding.service.service)?, binding, staging, current)
    }

    // Called after the new visit has exclusively reserved the neutral record.
    // An older scoped job can belong to a V1 reservation that never named its account.
    fn open_reserved(base: &Path, binding: Binding, staging: &mut [u8], current: impl Fn() -> Option<Binding>) -> io::Result<Self> {
        binding.check(current())?;
        if staging.len() != IMAGE_SIZE { return Err(invalid()); }
        let root = binding.directory(base);
        if root.join("intent").try_exists()? || root.join("intent.preparing").try_exists()? {
            if let Err(error) = recovery::reconcile(base, &binding.scope, false, staging) {
                staging.fill(0);
                return Err(error);
            }
        }
        Self::open_at(base, binding, staging, current)
    }

    fn open_at(
        base: &Path,
        binding: Binding,
        staging: &mut [u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<Self> {
        binding.check(current())?;
        if staging.len() != IMAGE_SIZE {
            return Err(invalid());
        }
        let root = binding.directory(base);
        let prior = || -> io::Result<Option<Header>> {
            if root.join("intent").try_exists()? || root.join("intent.preparing").try_exists()? || root.join("image.tmp").try_exists()? {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let Some(header) = verified_image(&root.join("image.bin"), &binding.scope, staging)? else {
                // Only commit creates the account's image directory. An existing
                // directory without its live image is a damaged store, not first use.
                if root.try_exists()? {
                    return Err(invalid());
                }
                staging.fill(0);
                return Ok(None);
            };
            Ok(Some(header))
        }();
        match prior.and_then(|h| {
            binding.check(current())?;
            Ok(h)
        }) {
            Ok(previous) => Ok(Self {
                binding,
                root,
                previous,
                uncertain: false,
            }),
            Err(e) => {
                staging.fill(0);
                Err(e)
            }
        }
    }

    pub(crate) fn has_image(&self) -> bool {
        self.previous.is_some()
    }

    /// Source is the binding captured by the native job; current is sampled on the worker.
    /// On return, success includes the private file flush and publication. A failed transaction
    /// cannot be retried from an in-memory token or silently promoted after restart.
    pub(crate) fn commit(
        &mut self,
        source: Binding,
        image: &[u8],
        current: impl Fn() -> Option<Binding>,
    ) -> io::Result<()> {
        self.binding.check(Some(source))?;
        self.binding.check(current())?;
        if self.uncertain {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let expected = image_header(&self.binding.scope, image)?;
        let live = self.root.join("image.bin");
        let next = self.root.join("image.tmp");
        let prev = self.root.join("image.prev");
        let intent = self.root.join("intent");
        if intent.try_exists()? || next.try_exists()? {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if read_header(&live)?.map(|(_, h)| h) != self.previous {
            return Err(invalid());
        }
        if self.previous == Some(expected) {
            return self.binding.check(current());
        }
        fs::create_dir_all(&self.root)?;
        self.uncertain = true;
        recovery::publish_record(&intent, &expected)?;
        write_record(&next, &expected, image)?;
        self.binding.check(current())?;
        if self.previous.is_some() {
            remove(&prev)?;
            fs::rename(&live, &prev)?;
            sync_directory(&self.root)?;
        }
        self.binding.check(current())?;
        fs::rename(&next, &live)?;
        sync_directory(&self.root)?;
        self.binding.check(current())?;
        fs::remove_file(intent)?;
        sync_directory(&self.root)?;
        self.previous = Some(expected);
        self.uncertain = false;
        Ok(())
    }
}
mod recovery;
pub(crate) mod resident;
pub(crate) mod visit;

#[cfg(test)]
mod tests;
