use crate::relay::quickplay::eden_nso::{Admitted, Routes};
use std::{io, time::Instant};

impl Routes {
    /// The pairing editor calls this before publishing READY. All SDK objects
    /// stay on this worker and are disposed on success, error or cancellation.
    pub fn verify_switch(self, ca_pem: &[u8], deadline: Instant) -> io::Result<Admitted> {
        let bound = self.owner();
        let current = || super::preparing_service(u64::from(bound.generation.get()));
        let check = || {
            if current() != Some(bound) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        };
        check()?;
        if !super::retail_tcp::fixed_names::available() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let digest = self.leaf_pin().ok_or(io::ErrorKind::InvalidData)?;
        self.verify_roles(std::sync::Arc::from(ca_pem), current, |endpoint, ca| {
            let _permit = super::park::permit(bound)?;
            let server = endpoint
                .tls_name
                .as_ref()
                .ok_or(io::ErrorKind::InvalidData)?;
            super::super::https_probe::sdk::verify_companion(
                bound,
                endpoint.listener,
                server,
                ca,
                &digest,
                check,
            )
        })
    }
}

impl Admitted {
    /// Invoked by the editor after the two verified handshakes and the common
    /// save-view attachment. The existing account owner withdraws by binding.
    pub fn publish_fixture_seat(
        self,
        seat: crate::relay::quickplay::eden_nso::seat::Seat,
    ) -> io::Result<()> {
        super::account::publish_companion(self, seat)
    }
}

// The selecting worker calls prepare before publishing the common private
// image. Keep the admission evidence and seat together until that image attaches.
pub(in crate::runtime) struct Prepared {
    pub(crate) image: crate::relay::quickplay::private_image::Binding,
    pub(crate) routes: Admitted,
    pub(crate) seat: crate::relay::quickplay::eden_nso::seat::Seat,
}

impl Prepared {
    pub(in crate::runtime) fn open(bound: super::BoundService, deadline: Instant) -> io::Result<Self> {
        use crate::https::{Scratch, BODY_LIMIT};
        use crate::relay::quickplay::eden_nso::{descriptor::{Descriptor, PUBLIC_CA}, seat::Seat};
        use std::{fs::File, path::Path, time::Duration};
        if super::preparing_service(u64::from(bound.generation.get())) != Some(bound)
            || bound.service != super::ServiceId::EdenNso {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let dir = Path::new("sd:/ultimate/smash-switch-connect/eden-nso");
        let read = |name: &str| -> io::Result<Scratch> {
            let file = &mut File::open(dir.join(name))?;
            let bytes = Scratch::read_limited(file, BODY_LIMIT + 1)?;
            if bytes.bytes().len() > BODY_LIMIT { return Err(io::ErrorKind::InvalidData.into()); }
            Ok(bytes)
        };
        let descriptor = Descriptor::parse(bound, read("companion.json")?.bytes())?;
        let verified = descriptor.routes.verify_switch(read(PUBLIC_CA)?.bytes(), deadline)?;
        let mut attempt = [0; 8];
        crate::entropy::fill(&mut attempt)?;
        let image = crate::relay::quickplay::private_image::Binding::companion(&verified, descriptor.number, attempt)?;
        // The image binding and the token cache have different lifetimes.
        let mut nonce = [0; 32];
        crate::entropy::fill(&mut nonce)?;
        let mut token = [0; 64];
        crate::https::login::hex_state(&nonce, &mut token);
        crate::https::wipe(&mut nonce);
        // The LAN fixture documents a twenty-minute native cache lifetime.
        // Its receiver uses the seat's registered login and skips token verification.
        let seat = Seat::new(bound, descriptor.number, descriptor.country, &token,
            Instant::now() + Duration::from_secs(20 * 60));
        crate::https::wipe(&mut token);
        Ok(Self { routes: verified, seat: seat?, image })
    }
}
